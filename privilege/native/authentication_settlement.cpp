#include "authentication_settlement.hpp"
#include "lifecycle_lock.hpp"
#include "types.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <dirent.h>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <linux/fs.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <system_error>
#include <unistd.h>
#include <utility>
#include <variant>
#include <vector>

namespace omarchy::privilege {
namespace {

constexpr char state_directory[]{"/var/lib/omarchy-privilege"};
constexpr char ledger_name[]{"authentication-settlement-v1"};
constexpr char initialized_name[]{".initialized-v1"};
constexpr std::string_view initialized_contents{"version=1\n"};
constexpr std::size_t maximum_record_bytes{1'024U};
constexpr mode_t ledger_mode{0700U};
constexpr mode_t record_mode{0600U};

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
    auto reset(const int replacement = -1) noexcept -> void {
        if (descriptor_ >= 0) {
            static_cast<void>(::close(descriptor_));
        }
        descriptor_ = replacement;
    }

  private:
    int descriptor_;
};

// Every mutation holds this lock from its state check through the durable rename.  The lock is
// local to the authentication ledger so launcher hooks do not need the broader lifecycle lock;
// callers that already hold that lock acquire it before this one. Readers hold a shared lock for
// their complete directory snapshot, so they cannot accept a half-transitioned ledger.
class LedgerLock final {
  public:
    LedgerLock(const LedgerLock &) = delete;
    auto operator=(const LedgerLock &) -> LedgerLock & = delete;
    LedgerLock(LedgerLock &&other) noexcept : descriptor_{std::exchange(other.descriptor_, -1)} {}
    auto operator=(LedgerLock &&other) noexcept -> LedgerLock & {
        if (this != &other) {
            release();
            descriptor_ = std::exchange(other.descriptor_, -1);
        }
        return *this;
    }

    ~LedgerLock() { release(); }

  private:
    explicit LedgerLock(const int descriptor) noexcept : descriptor_{descriptor} {}

    auto release() noexcept -> void {
        if (descriptor_ >= 0) {
            static_cast<void>(::flock(descriptor_, LOCK_UN));
            descriptor_ = -1;
        }
    }

    int descriptor_;

    friend auto acquire_ledger_lock(int directory, int operation) -> Result<LedgerLock>;
};

[[nodiscard]] auto acquire_ledger_lock(const int directory, const int operation)
    -> Result<LedgerLock> {
    while (::flock(directory, operation) != 0) {
        if (errno != EINTR) {
            return std::unexpected{Error::unavailable};
        }
    }
    return LedgerLock{directory};
}

[[nodiscard]] auto valid_hex(const std::string_view value, const std::size_t length) noexcept
    -> bool {
    return value.size() == length && std::ranges::all_of(value, [](const char character) {
               return (character >= '0' && character <= '9') ||
                      (character >= 'a' && character <= 'f');
           });
}

[[nodiscard]] auto valid_nonzero(const std::array<std::byte, 16> &value) noexcept -> bool {
    return std::ranges::any_of(value, [](const std::byte byte) { return byte != std::byte{}; });
}

[[nodiscard]] auto valid_evidence(const AuthenticationSettlementEvidence &evidence) noexcept
    -> bool {
    return valid_nonzero(evidence.request_id.value) && valid_nonzero(evidence.route_id.value) &&
           valid_nonzero(evidence.scope_id.value) && evidence.caller_uid > 0U &&
           evidence.caller_pid > 0 && evidence.caller_start_identity > 0U &&
           evidence.caller_cgroup > 0U && evidence.broker_pid > 0 &&
           evidence.broker_start_identity > 0U && evidence.boot.value.size() == 32U &&
           evidence.profile_epoch > 0U && evidence.policy_generation > 0U;
}

[[nodiscard]] auto encode_hex(const std::span<const std::byte> value) -> std::string {
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string encoded;
    encoded.reserve(value.size() * 2U);
    for (const std::byte byte : value) {
        const auto octet = std::to_integer<unsigned int>(byte);
        encoded.push_back(digits[octet >> 4U]);
        encoded.push_back(digits[octet & 0x0fU]);
    }
    return encoded;
}

template <typename Number>
[[nodiscard]] auto parse_decimal(const std::string_view value) -> std::optional<Number> {
    Number parsed{};
    if (value.empty() || (value.size() > 1U && value.front() == '0') || value.front() == '-') {
        return std::nullopt;
    }
    const auto [last, error] = std::from_chars(value.data(), value.data() + value.size(), parsed);
    return error == std::errc{} && last == value.data() + value.size() && parsed > 0
               ? std::optional{parsed}
               : std::nullopt;
}

[[nodiscard]] auto decode_hex_id(const std::string_view value) -> std::optional<RequestId> {
    if (!valid_hex(value, 32U)) {
        return std::nullopt;
    }
    RequestId id{};
    for (std::size_t index{}; index < id.value.size(); ++index) {
        const auto nibble = [](const char character) -> unsigned int {
            return character <= '9' ? static_cast<unsigned int>(character - '0')
                                    : static_cast<unsigned int>(character - 'a' + 10);
        };
        id.value[index] = static_cast<std::byte>((nibble(value[index * 2U]) << 4U) |
                                                 nibble(value[index * 2U + 1U]));
    }
    return valid_nonzero(id.value) ? std::optional{id} : std::nullopt;
}

[[nodiscard]] auto decode_hex_boot(const std::string_view value) -> std::optional<BootIdentity> {
    if (!valid_hex(value, 64U)) {
        return std::nullopt;
    }
    BootIdentity boot{.value = Bytes(32U)};
    for (std::size_t index{}; index < boot.value.size(); ++index) {
        const auto nibble = [](const char character) -> unsigned int {
            return character <= '9' ? static_cast<unsigned int>(character - '0')
                                    : static_cast<unsigned int>(character - 'a' + 10);
        };
        boot.value[index] = static_cast<std::byte>((nibble(value[index * 2U]) << 4U) |
                                                   nibble(value[index * 2U + 1U]));
    }
    return std::ranges::any_of(boot.value, [](const std::byte byte) { return byte != std::byte{}; })
               ? std::optional{std::move(boot)}
               : std::nullopt;
}

[[nodiscard]] auto state_text(const AuthenticationSettlementState state) noexcept
    -> std::string_view {
    switch (state) {
    case AuthenticationSettlementState::prepared:
        return "prepared";
    case AuthenticationSettlementState::authenticating:
        return "authenticating";
    case AuthenticationSettlementState::settled:
        return "settled";
    }
    return {};
}

[[nodiscard]] auto parse_state(const std::string_view value)
    -> std::optional<AuthenticationSettlementState> {
    if (value == "prepared") {
        return AuthenticationSettlementState::prepared;
    }
    if (value == "authenticating") {
        return AuthenticationSettlementState::authenticating;
    }
    if (value == "settled") {
        return AuthenticationSettlementState::settled;
    }
    return std::nullopt;
}

struct Record final {
    AuthenticationSettlementEvidence evidence;
    AuthenticationSettlementState state{AuthenticationSettlementState::prepared};
};

[[nodiscard]] auto encode(const Record &record) -> Result<std::string> {
    if (!valid_evidence(record.evidence)) {
        return std::unexpected{Error::invalid_input};
    }
    const std::string_view state = state_text(record.state);
    if (state.empty()) {
        return std::unexpected{Error::invalid_input};
    }
    const auto &value = record.evidence;
    return "version=1\nrequest_id=" + encode_hex(value.request_id.value) +
           "\nroute_id=" + encode_hex(value.route_id.value) +
           "\nscope_id=" + encode_hex(value.scope_id.value) +
           "\ncaller_uid=" + std::to_string(value.caller_uid) +
           "\ncaller_pid=" + std::to_string(value.caller_pid) +
           "\ncaller_start_identity=" + std::to_string(value.caller_start_identity) +
           "\ncaller_cgroup=" + std::to_string(value.caller_cgroup) +
           "\nbroker_pid=" + std::to_string(value.broker_pid) +
           "\nbroker_start_identity=" + std::to_string(value.broker_start_identity) +
           "\nboot_sha256=" + encode_hex(value.boot.value) +
           "\nprofile_epoch=" + std::to_string(value.profile_epoch) +
           "\npolicy_generation=" + std::to_string(value.policy_generation) +
           "\nstate=" + std::string{state} + '\n';
}

[[nodiscard]] auto parse(const std::string_view contents) -> Result<Record> {
    constexpr std::array<std::string_view, 14U> keys{
        "version",
        "request_id",
        "route_id",
        "scope_id",
        "caller_uid",
        "caller_pid",
        "caller_start_identity",
        "caller_cgroup",
        "broker_pid",
        "broker_start_identity",
        "boot_sha256",
        "profile_epoch",
        "policy_generation",
        "state",
    };
    std::array<std::string_view, keys.size()> values{};
    std::size_t offset{};
    for (std::size_t index{}; index < keys.size(); ++index) {
        const std::size_t newline = contents.find('\n', offset);
        if (newline == std::string_view::npos) {
            return std::unexpected{Error::invalid_input};
        }
        const std::string_view line = contents.substr(offset, newline - offset);
        const std::string prefix = std::string{keys[index]} + "=";
        if (!line.starts_with(prefix)) {
            return std::unexpected{Error::invalid_input};
        }
        values[index] = line.substr(prefix.size());
        offset = newline + 1U;
    }
    if (offset != contents.size() || values[0] != "1") {
        return std::unexpected{Error::invalid_input};
    }
    const auto request = decode_hex_id(values[1]);
    const auto route = decode_hex_id(values[2]);
    const auto scope = decode_hex_id(values[3]);
    const auto caller_uid = parse_decimal<UserId>(values[4]);
    const auto caller_pid = parse_decimal<ProcessId>(values[5]);
    const auto caller_start = parse_decimal<ProcessStartIdentity>(values[6]);
    const auto caller_cgroup = parse_decimal<CgroupIdentity>(values[7]);
    const auto broker_pid = parse_decimal<ProcessId>(values[8]);
    const auto broker_start = parse_decimal<ProcessStartIdentity>(values[9]);
    const auto boot = decode_hex_boot(values[10]);
    const auto epoch = parse_decimal<PolicyGeneration>(values[11]);
    const auto generation = parse_decimal<PolicyGeneration>(values[12]);
    const auto state = parse_state(values[13]);
    if (!request.has_value() || !route.has_value() || !scope.has_value() ||
        !caller_uid.has_value() || !caller_pid.has_value() || !caller_start.has_value() ||
        !caller_cgroup.has_value() || !broker_pid.has_value() || !broker_start.has_value() ||
        !boot.has_value() || !epoch.has_value() || !generation.has_value() || !state.has_value()) {
        return std::unexpected{Error::invalid_input};
    }
    Record parsed{
        .evidence =
            {
                .request_id = *request,
                .route_id = RouteId{.value = route->value},
                .scope_id = *scope,
                .caller_uid = *caller_uid,
                .caller_pid = *caller_pid,
                .caller_start_identity = *caller_start,
                .caller_cgroup = *caller_cgroup,
                .broker_pid = *broker_pid,
                .broker_start_identity = *broker_start,
                .boot = *boot,
                .profile_epoch = *epoch,
                .policy_generation = *generation,
            },
        .state = *state,
    };
    const auto canonical = encode(parsed);
    return canonical.has_value() && *canonical == contents
               ? Result<Record>{std::move(parsed)}
               : Result<Record>{std::unexpected{Error::invalid_input}};
}

[[nodiscard]] auto root_owned_directory() -> Result<Descriptor> {
    if (::geteuid() != 0) {
        return std::unexpected{Error::denied};
    }
    Descriptor current{::open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (current.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    for (const std::filesystem::path &component :
         std::filesystem::path{state_directory}.relative_path()) {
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
    if (::fstat(current.get(), &metadata) != 0 || !S_ISDIR(metadata.st_mode) ||
        metadata.st_uid != 0 || (metadata.st_mode & 07777U) != 0755U) {
        return std::unexpected{Error::denied};
    }
    return current;
}

[[nodiscard]] auto checked_ledger_directory(const int parent, const bool test_harness)
    -> Result<Descriptor> {
    Descriptor directory{
        ::openat(parent, ledger_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    const uid_t expected_uid = test_harness ? ::geteuid() : 0U;
    if (directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 ||
        !S_ISDIR(metadata.st_mode) || metadata.st_uid != expected_uid ||
        (metadata.st_mode & 07777U) != ledger_mode) {
        return std::unexpected{Error::denied};
    }
    return directory;
}

#ifdef OMARCHY_PRIVILEGE_AUTHENTICATION_SETTLEMENT_TEST_HARNESS
[[nodiscard]] auto checked_test_directory(const std::filesystem::path &path) -> Result<Descriptor> {
    Descriptor directory{::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (directory.get() < 0 || ::fstat(directory.get(), &metadata) != 0 ||
        !S_ISDIR(metadata.st_mode) || metadata.st_uid != ::geteuid() ||
        (metadata.st_mode & 07777U) != ledger_mode) {
        return std::unexpected{Error::denied};
    }
    return directory;
}
#endif

[[nodiscard]] auto random_temporary_name(const std::string_view id) -> Result<std::string> {
    std::array<std::uint8_t, 8U> random{};
    if (::getrandom(random.data(), random.size(), 0U) != static_cast<ssize_t>(random.size())) {
        return std::unexpected{Error::unavailable};
    }
    constexpr std::string_view digits{"0123456789abcdef"};
    std::string name{".temporary-"};
    name += id;
    name.push_back('-');
    for (const std::uint8_t byte : random) {
        name.push_back(digits[byte >> 4U]);
        name.push_back(digits[byte & 0x0fU]);
    }
    return name;
}

[[nodiscard]] auto write_all(const int descriptor, const std::string_view contents)
    -> Result<void> {
    std::size_t position{};
    while (position < contents.size()) {
        const ssize_t written =
            ::write(descriptor, contents.data() + position, contents.size() - position);
        if (written <= 0) {
            return std::unexpected{Error::unavailable};
        }
        position += static_cast<std::size_t>(written);
    }
    return {};
}

[[nodiscard]] auto initialized_marker_is_valid_for(const int directory, const uid_t owner)
    -> Result<void> {
    const Descriptor marker{
        ::openat(directory, initialized_name, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (marker.get() < 0 || ::fstat(marker.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != owner || metadata.st_nlink != 1 ||
        (metadata.st_mode & 07777U) != record_mode ||
        std::cmp_not_equal(metadata.st_size, initialized_contents.size())) {
        return std::unexpected{Error::denied};
    }
    std::array<char, initialized_contents.size()> contents{};
    const ssize_t read = ::read(marker.get(), contents.data(), contents.size());
    return std::cmp_equal(read, contents.size()) &&
                   std::string_view{contents.data(), contents.size()} == initialized_contents
               ? Result<void>{}
               : Result<void>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto initialized_marker_is_valid(const int directory) -> Result<void> {
    return initialized_marker_is_valid_for(directory, 0U);
}

[[nodiscard]] auto write_initialized_marker(const int directory) -> Result<void> {
    const Descriptor marker{::openat(directory, initialized_name,
                                     O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                                     record_mode)};
    if (marker.get() < 0) {
        return std::unexpected{errno == EEXIST ? Error::denied : Error::unavailable};
    }
    const auto written = write_all(marker.get(), initialized_contents);
    if (!written.has_value() || ::fsync(marker.get()) != 0 || ::fsync(directory) != 0) {
        return std::unexpected{written.has_value() ? Error::unknown_execution_outcome
                                                   : written.error()};
    }
    return {};
}

[[nodiscard]] auto write_record(const int directory, const Record &record, const bool replace)
    -> Result<void> {
    const auto encoded = encode(record);
    const std::string id = encode_hex(record.evidence.request_id.value);
    const auto temporary = random_temporary_name(id);
    if (!encoded.has_value() || !temporary.has_value()) {
        return std::unexpected{encoded.has_value() ? temporary.error() : encoded.error()};
    }
    Descriptor file{::openat(directory, temporary->c_str(),
                             O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, record_mode)};
    if (file.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    const auto written = write_all(file.get(), *encoded);
    if (!written.has_value() || ::fsync(file.get()) != 0) {
        static_cast<void>(::unlinkat(directory, temporary->c_str(), 0));
        return std::unexpected{written.has_value() ? Error::unavailable : written.error()};
    }
    file.reset();
    const unsigned int flags = replace ? 0U : RENAME_NOREPLACE;
    if (::syscall(SYS_renameat2, directory, temporary->c_str(), directory, id.c_str(), flags) !=
        0) {
        const int error = errno;
        static_cast<void>(::unlinkat(directory, temporary->c_str(), 0));
        return std::unexpected{!replace && error == EEXIST ? Error::denied
                                                           : Error::unknown_execution_outcome};
    }
    if (::fsync(directory) != 0) {
        static_cast<void>(::unlinkat(directory, temporary->c_str(), 0));
        return std::unexpected{Error::unknown_execution_outcome};
    }
    return {};
}

[[nodiscard]] auto read_record(const int directory, const RequestId &id) -> Result<Record> {
    const std::string name = encode_hex(id.value);
    Descriptor const file{
        ::openat(directory, name.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)};
    struct stat metadata{};
    if (file.get() < 0 || ::fstat(file.get(), &metadata) != 0 || !S_ISREG(metadata.st_mode) ||
        metadata.st_uid != ::geteuid() || (metadata.st_mode & 07777U) != record_mode ||
        metadata.st_size < 0 || std::cmp_greater(metadata.st_size, maximum_record_bytes)) {
        return std::unexpected{Error::denied};
    }
    std::string contents(static_cast<std::size_t>(metadata.st_size), '\0');
    std::size_t position{};
    while (position < contents.size()) {
        const ssize_t count =
            ::read(file.get(), contents.data() + position, contents.size() - position);
        if (count <= 0) {
            return std::unexpected{Error::unavailable};
        }
        position += static_cast<std::size_t>(count);
    }
    const auto parsed = parse(contents);
    return parsed.has_value() && parsed->evidence.request_id.value == id.value
               ? parsed
               : Result<Record>{std::unexpected{Error::denied}};
}

[[nodiscard]] auto audit_interrupted(const int directory, const uid_t owner, const RequestId &id)
    -> Result<InterruptedAuthenticationAudit> {
    const auto lock = acquire_ledger_lock(directory, LOCK_SH);
    if (!lock.has_value() || !initialized_marker_is_valid_for(directory, owner).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto record = read_record(directory, id);
    if (!record.has_value()) {
        return std::unexpected{record.error()};
    }
    if (record->state != AuthenticationSettlementState::authenticating) {
        return std::unexpected{Error::denied};
    }
    // The parser already requires the persisted bytes to equal this canonical encoding.
    auto bytes = encode(*record);
    if (!bytes.has_value()) {
        return std::unexpected{bytes.error()};
    }
    return InterruptedAuthenticationAudit{.evidence = record->evidence, .bytes = std::move(*bytes)};
}

[[nodiscard]] auto scan(const int directory, const BootIdentity &boot,
                        const PolicyGeneration profile_epoch,
                        const PolicyGeneration policy_generation) -> Result<std::size_t> {
    if (boot.value.size() != 32U || profile_epoch == 0U || policy_generation == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    Descriptor copy{::openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (copy.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    DIR *const raw = ::fdopendir(copy.release());
    if (raw == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    class Directory final {
      public:
        explicit Directory(DIR *value) noexcept : value_{value} {}
        ~Directory() { static_cast<void>(::closedir(value_)); }
        Directory(const Directory &) = delete;
        auto operator=(const Directory &) -> Directory & = delete;

      private:
        DIR *value_;
    } const opened{raw};
    std::size_t settled{};
    for (;;) {
        errno = 0;
        dirent *const entry = ::readdir(raw);
        if (entry == nullptr) {
            return errno == 0 ? Result<std::size_t>{settled}
                              : Result<std::size_t>{std::unexpected{Error::unavailable}};
        }
        const std::string_view name{entry->d_name};
        if (name == "." || name == ".." || name == ".nobackup" || name == initialized_name) {
            continue;
        }
        const auto id = decode_hex_id(name);
        if (!id.has_value()) {
            return std::unexpected{Error::denied};
        }
        const auto record = read_record(directory, *id);
        if (!record.has_value() || record->state != AuthenticationSettlementState::settled ||
            record->evidence.boot.value != boot.value ||
            record->evidence.profile_epoch != profile_epoch ||
            record->evidence.policy_generation != policy_generation) {
            return std::unexpected{Error::denied};
        }
        ++settled;
    }
}

[[nodiscard]] auto validate_existing_records(const int directory) -> Result<void> {
    Descriptor copy{::openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (copy.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    DIR *const raw = ::fdopendir(copy.release());
    if (raw == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    class Directory final {
      public:
        explicit Directory(DIR *value) noexcept : value_{value} {}
        ~Directory() { static_cast<void>(::closedir(value_)); }
        Directory(const Directory &) = delete;
        auto operator=(const Directory &) -> Directory & = delete;

      private:
        DIR *value_;
    } const opened{raw};
    for (;;) {
        errno = 0;
        dirent *const entry = ::readdir(raw);
        if (entry == nullptr) {
            return errno == 0 ? Result<void>{} : Result<void>{std::unexpected{Error::unavailable}};
        }
        const std::string_view name{entry->d_name};
        if (name == "." || name == ".." || name == ".nobackup" || name == initialized_name) {
            continue;
        }
        const auto id = decode_hex_id(name);
        if (!id.has_value() || !read_record(directory, *id).has_value()) {
            return std::unexpected{Error::denied};
        }
    }
}

[[nodiscard]] auto next_directory_entry(DIR *const directory)
    -> Result<std::optional<std::string_view>> {
    errno = 0;
    const dirent *const entry = ::readdir(directory);
    if (entry == nullptr) {
        return errno == 0
                   ? Result<std::optional<std::string_view>>{std::nullopt}
                   : Result<std::optional<std::string_view>>{std::unexpected{Error::unavailable}};
    }
    return std::string_view{entry->d_name};
}

[[nodiscard]] auto retire_historical_records(const int directory, const BootIdentity &boot,
                                             const PolicyGeneration profile_epoch,
                                             const PolicyGeneration policy_generation)
    -> Result<std::size_t> {
    if (boot.value.size() != 32U || profile_epoch == 0U || policy_generation == 0U) {
        return std::unexpected{Error::invalid_input};
    }
    Descriptor copy{::openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (copy.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    DIR *const raw = ::fdopendir(copy.release());
    if (raw == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    class Directory final {
      public:
        explicit Directory(DIR *value) noexcept : value_{value} {}
        ~Directory() { static_cast<void>(::closedir(value_)); }
        Directory(const Directory &) = delete;
        auto operator=(const Directory &) -> Directory & = delete;

      private:
        DIR *value_;
    } const opened{raw};
    std::vector<std::string> retired;
    for (;;) {
        const auto entry = next_directory_entry(raw);
        if (!entry.has_value()) {
            return std::unexpected{entry.error()};
        }
        if (!entry->has_value()) {
            break;
        }
        const std::string_view name{**entry};
        if (name == "." || name == ".." || name == ".nobackup" || name == initialized_name) {
            continue;
        }
        const auto id = decode_hex_id(name);
        const auto record = id.has_value() ? read_record(directory, *id)
                                           : Result<Record>{std::unexpected{Error::denied}};
        if (!record.has_value() || record->state != AuthenticationSettlementState::settled) {
            return std::unexpected{Error::denied};
        }
        if (record->evidence.boot.value != boot.value ||
            record->evidence.profile_epoch != profile_epoch ||
            record->evidence.policy_generation != policy_generation) {
            retired.emplace_back(name);
        }
    }
    for (const std::string &name : retired) {
        if (::unlinkat(directory, name.c_str(), 0) != 0) {
            return std::unexpected{Error::unknown_execution_outcome};
        }
    }
    if (!retired.empty() && ::fsync(directory) != 0) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    return retired.size();
}

[[nodiscard]] auto transition(const int directory, const RequestId &request_id,
                              const AuthenticationSettlementState required,
                              const AuthenticationSettlementState next) -> Result<void> {
    const auto prior = read_record(directory, request_id);
    if (!prior.has_value() || prior->state != required) {
        return std::unexpected{Error::denied};
    }
    return write_record(directory, Record{.evidence = prior->evidence, .state = next}, true);
}

[[nodiscard]] auto settle_cancelled(const int directory, const ExecutionResult &result)
    -> Result<void> {
    if (!std::holds_alternative<NotStarted>(result.outcome)) {
        return std::unexpected{Error::denied};
    }
    return transition(directory, result.request_id, AuthenticationSettlementState::prepared,
                      AuthenticationSettlementState::settled);
}

struct LedgerInspection final {
    bool has_records{};
    bool has_boot_record{};
    bool has_unsettled_record{};
};

// Reads every durable record. A malformed record refuses instead of being skipped, so an
// unreadable file can never look like the absence of authentication on this boot.
[[nodiscard]] auto inspect_records(const int directory, const BootIdentity &boot)
    -> Result<LedgerInspection> {
    if (boot.value.size() != 32U) {
        return std::unexpected{Error::invalid_input};
    }
    Descriptor copy{::openat(directory, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW)};
    if (copy.get() < 0) {
        return std::unexpected{Error::unavailable};
    }
    DIR *const raw = ::fdopendir(copy.release());
    if (raw == nullptr) {
        return std::unexpected{Error::unavailable};
    }
    class Directory final {
      public:
        explicit Directory(DIR *value) noexcept : value_{value} {}
        ~Directory() { static_cast<void>(::closedir(value_)); }
        Directory(const Directory &) = delete;
        auto operator=(const Directory &) -> Directory & = delete;

      private:
        DIR *value_;
    } const opened{raw};
    LedgerInspection inspection;
    for (;;) {
        const auto entry = next_directory_entry(raw);
        if (!entry.has_value()) {
            return std::unexpected{entry.error()};
        }
        if (!entry->has_value()) {
            return inspection;
        }
        const std::string_view name{**entry};
        if (name == "." || name == ".." || name == ".nobackup" || name == initialized_name) {
            continue;
        }
        inspection.has_records = true;
        const auto id = decode_hex_id(name);
        const auto record = id.has_value() ? read_record(directory, *id)
                                           : Result<Record>{std::unexpected{Error::denied}};
        if (!record.has_value()) {
            return std::unexpected{Error::denied};
        }
        if (record->evidence.boot.value == boot.value) {
            inspection.has_boot_record = true;
        }
        if (record->state != AuthenticationSettlementState::settled) {
            inspection.has_unsettled_record = true;
        }
    }
}

// A crash between creating the directory and writing its marker leaves a directory that is
// empty and unmarked. Only that exact state is completed; a directory holding any record
// without a marker still refuses, because it cannot be proven to be a ledger.
[[nodiscard]] auto initialize_ledger_directory(const int ledger, const bool created,
                                               const uid_t marker_owner) -> Result<void> {
    const auto lock = acquire_ledger_lock(ledger, LOCK_EX);
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    bool write_marker = created;
    if (!created) {
        struct stat metadata{};
        const bool marker_absent =
            ::fstatat(ledger, initialized_name, &metadata, AT_SYMLINK_NOFOLLOW) != 0 &&
            errno == ENOENT;
        if (marker_absent) {
            const BootIdentity placeholder{.value = Bytes(32U, std::byte{})};
            const auto inspection = inspect_records(ledger, placeholder);
            if (!inspection.has_value() || inspection->has_records) {
                return std::unexpected{Error::denied};
            }
            write_marker = true;
        }
    }
    if (write_marker) {
        const auto marker = write_initialized_marker(ledger);
        if (!marker.has_value()) {
            return std::unexpected{marker.error()};
        }
    }
    const auto marker = initialized_marker_is_valid_for(ledger, marker_owner);
    return marker.has_value() ? validate_existing_records(ledger)
                              : Result<void>{std::unexpected{marker.error()}};
}

} // namespace

auto AuthenticationSettlementLedger::initialize_root_owned() -> Result<void> {
    const auto parent = root_owned_directory();
    if (!parent.has_value()) {
        return std::unexpected{parent.error()};
    }
    const bool created = ::mkdirat(parent->get(), ledger_name, ledger_mode) == 0;
    if (!created && errno != EEXIST) {
        return std::unexpected{Error::unavailable};
    }
    if (::fsync(parent->get()) != 0) {
        return std::unexpected{Error::unknown_execution_outcome};
    }
    const auto ledger = checked_ledger_directory(parent->get(), false);
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    return initialize_ledger_directory(ledger->get(), created, 0U);
}

auto AuthenticationSettlementLedger::has_records_for_boot(const BootIdentity &boot)
    -> Result<bool> {
    const auto parent = root_owned_directory();
    const auto ledger = parent.has_value() ? checked_ledger_directory(parent->get(), false)
                                           : Result<Descriptor>{std::unexpected{parent.error()}};
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const auto lock = acquire_ledger_lock(ledger->get(), LOCK_SH);
    if (!lock.has_value() || !initialized_marker_is_valid(ledger->get()).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto inspection = inspect_records(ledger->get(), boot);
    return inspection.has_value() ? Result<bool>{inspection->has_boot_record}
                                  : Result<bool>{std::unexpected{inspection.error()}};
}

auto AuthenticationSettlementLedger::has_unsettled_records() -> Result<bool> {
    const auto parent = root_owned_directory();
    const auto ledger = parent.has_value() ? checked_ledger_directory(parent->get(), false)
                                           : Result<Descriptor>{std::unexpected{parent.error()}};
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const auto lock = acquire_ledger_lock(ledger->get(), LOCK_SH);
    if (!lock.has_value() || !initialized_marker_is_valid(ledger->get()).has_value()) {
        return std::unexpected{Error::denied};
    }
    const BootIdentity placeholder{.value = Bytes(32U, std::byte{})};
    const auto inspection = inspect_records(ledger->get(), placeholder);
    return inspection.has_value() ? Result<bool>{inspection->has_unsettled_record}
                                  : Result<bool>{std::unexpected{inspection.error()}};
}

auto AuthenticationSettlementLedger::audit_interrupted_for_lifecycle(const RequestId &request_id)
    -> Result<InterruptedAuthenticationAudit> {
    const auto parent = root_owned_directory();
    const auto ledger = parent.has_value() ? checked_ledger_directory(parent->get(), false)
                                           : Result<Descriptor>{std::unexpected{parent.error()}};
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    return audit_interrupted(ledger->get(), 0U, request_id);
}

auto AuthenticationSettlementLedger::write_prepared(
    const AuthenticationSettlementEvidence &evidence) -> Result<void> {
    const auto parent = root_owned_directory();
    const auto ledger = parent.has_value() ? checked_ledger_directory(parent->get(), false)
                                           : Result<Descriptor>{std::unexpected{parent.error()}};
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const auto lock = acquire_ledger_lock(ledger->get(), LOCK_EX);
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto marker = initialized_marker_is_valid(ledger->get());
    return marker.has_value() ? write_record(ledger->get(), Record{.evidence = evidence}, false)
                              : Result<void>{std::unexpected{marker.error()}};
}

auto AuthenticationSettlementLedger::transition(const RequestId &request_id,
                                                const AuthenticationSettlementState state)
    -> Result<void> {
    const auto parent = root_owned_directory();
    const auto ledger = parent.has_value() ? checked_ledger_directory(parent->get(), false)
                                           : Result<Descriptor>{std::unexpected{parent.error()}};
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const auto lock = acquire_ledger_lock(ledger->get(), LOCK_EX);
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    if (!initialized_marker_is_valid(ledger->get()).has_value()) {
        return std::unexpected{Error::denied};
    }
    if (state == AuthenticationSettlementState::authenticating) {
        return ::omarchy::privilege::transition(ledger->get(), request_id,
                                                AuthenticationSettlementState::prepared, state);
    }
    if (state == AuthenticationSettlementState::settled) {
        return ::omarchy::privilege::transition(
            ledger->get(), request_id, AuthenticationSettlementState::authenticating, state);
    }
    return std::unexpected{Error::invalid_input};
}

auto AuthenticationSettlementLedger::settle_cancelled_before_start(const ExecutionResult &result)
    -> Result<void> {
    const auto parent = root_owned_directory();
    const auto ledger = parent.has_value() ? checked_ledger_directory(parent->get(), false)
                                           : Result<Descriptor>{std::unexpected{parent.error()}};
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const auto lock = acquire_ledger_lock(ledger->get(), LOCK_EX);
    if (!lock.has_value() || !initialized_marker_is_valid(ledger->get()).has_value()) {
        return std::unexpected{Error::denied};
    }
    return settle_cancelled(ledger->get(), result);
}

auto AuthenticationSettlementLedger::verify_settled(const BootIdentity &boot,
                                                    const PolicyGeneration profile_epoch,
                                                    const PolicyGeneration policy_generation)
    -> Result<std::size_t> {
    const auto parent = root_owned_directory();
    const auto ledger = parent.has_value() ? checked_ledger_directory(parent->get(), false)
                                           : Result<Descriptor>{std::unexpected{parent.error()}};
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const auto lock = acquire_ledger_lock(ledger->get(), LOCK_SH);
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    if (!initialized_marker_is_valid(ledger->get()).has_value()) {
        return std::unexpected{Error::denied};
    }
    return ::omarchy::privilege::scan(ledger->get(), boot, profile_epoch, policy_generation);
}

auto AuthenticationSettlementLedger::retire_historical_settled(
    const LifecycleWriteLock &lifecycle_lock, const BootIdentity &boot,
    const PolicyGeneration profile_epoch, const PolicyGeneration policy_generation)
    -> Result<std::size_t> {
    if (!lifecycle_lock.valid()) {
        return std::unexpected{Error::denied};
    }
    const auto parent = root_owned_directory();
    const auto ledger = parent.has_value() ? checked_ledger_directory(parent->get(), false)
                                           : Result<Descriptor>{std::unexpected{parent.error()}};
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const auto lock = acquire_ledger_lock(ledger->get(), LOCK_EX);
    if (!lock.has_value() || !initialized_marker_is_valid(ledger->get()).has_value()) {
        return std::unexpected{Error::denied};
    }
    return retire_historical_records(ledger->get(), boot, profile_epoch, policy_generation);
}

auto AuthenticationSettlementLedger::decode_archived_interrupted(const RequestId &request_id,
                                                                 const std::string_view bytes)
    -> Result<InterruptedAuthenticationAudit> {
    if (bytes.size() > maximum_record_bytes) {
        return std::unexpected{Error::denied};
    }
    const auto record = parse(bytes);
    if (!record.has_value() || record->state != AuthenticationSettlementState::authenticating ||
        record->evidence.request_id.value != request_id.value) {
        return std::unexpected{Error::denied};
    }
    return InterruptedAuthenticationAudit{
        .evidence = record->evidence,
        .bytes = std::string{bytes},
    };
}

auto AuthenticationSettlementLedger::retire_verified_interrupted(
    const LifecycleWriteLock &lifecycle_lock, const InterruptedAuthenticationAudit &audit)
    -> Result<void> {
    if (!lifecycle_lock.valid()) {
        return std::unexpected{Error::denied};
    }
    const auto parent = root_owned_directory();
    const auto ledger = parent.has_value() ? checked_ledger_directory(parent->get(), false)
                                           : Result<Descriptor>{std::unexpected{parent.error()}};
    if (!ledger.has_value()) {
        return std::unexpected{ledger.error()};
    }
    const auto lock = acquire_ledger_lock(ledger->get(), LOCK_EX);
    if (!lock.has_value() || !initialized_marker_is_valid(ledger->get()).has_value()) {
        return std::unexpected{Error::denied};
    }
    const auto &id = audit.evidence.request_id;
    const auto name = encode_hex(id.value);
    struct stat metadata{};
    if (::fstatat(ledger->get(), name.c_str(), &metadata, AT_SYMLINK_NOFOLLOW) != 0) {
        return errno == ENOENT && ::fsync(ledger->get()) == 0
                   ? Result<void>{}
                   : Result<void>{std::unexpected{Error::unavailable}};
    }
    const auto record = read_record(ledger->get(), id);
    if (!record.has_value() || record->state != AuthenticationSettlementState::authenticating ||
        encode(*record) != audit.bytes) {
        return std::unexpected{Error::denied};
    }
    if (::unlinkat(ledger->get(), name.c_str(), 0) != 0 || ::fsync(ledger->get()) != 0) {
        return std::unexpected{Error::unavailable};
    }
    return {};
}

#ifdef OMARCHY_PRIVILEGE_AUTHENTICATION_SETTLEMENT_TEST_HARNESS
auto AuthenticationSettlementTestAccess::write_prepared(
    const AuthenticationSettlementTestPaths &paths,
    const AuthenticationSettlementEvidence &evidence) -> Result<void> {
    const auto directory = checked_test_directory(paths.directory);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto lock = acquire_ledger_lock(directory->get(), LOCK_EX);
    return lock.has_value() ? write_record(directory->get(), Record{.evidence = evidence}, false)
                            : Result<void>{std::unexpected{lock.error()}};
}

auto AuthenticationSettlementTestAccess::transition(const AuthenticationSettlementTestPaths &paths,
                                                    const RequestId &request_id,
                                                    const AuthenticationSettlementState state)
    -> Result<void> {
    const auto directory = checked_test_directory(paths.directory);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto lock = acquire_ledger_lock(directory->get(), LOCK_EX);
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    if (state == AuthenticationSettlementState::authenticating) {
        return ::omarchy::privilege::transition(directory->get(), request_id,
                                                AuthenticationSettlementState::prepared, state);
    }
    if (state == AuthenticationSettlementState::settled) {
        return ::omarchy::privilege::transition(
            directory->get(), request_id, AuthenticationSettlementState::authenticating, state);
    }
    return std::unexpected{Error::invalid_input};
}

auto AuthenticationSettlementTestAccess::settle_cancelled_before_start(
    const AuthenticationSettlementTestPaths &paths, const ExecutionResult &result) -> Result<void> {
    const auto directory = checked_test_directory(paths.directory);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto lock = acquire_ledger_lock(directory->get(), LOCK_EX);
    return lock.has_value() ? settle_cancelled(directory->get(), result)
                            : Result<void>{std::unexpected{lock.error()}};
}

auto AuthenticationSettlementTestAccess::read_evidence(
    const AuthenticationSettlementTestPaths &paths, const RequestId &request_id)
    -> Result<AuthenticationSettlementEvidence> {
    const auto directory = checked_test_directory(paths.directory);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto lock = acquire_ledger_lock(directory->get(), LOCK_SH);
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto record = read_record(directory->get(), request_id);
    return record.has_value()
               ? Result<AuthenticationSettlementEvidence>{record->evidence}
               : Result<AuthenticationSettlementEvidence>{std::unexpected{record.error()}};
}

auto AuthenticationSettlementTestAccess::audit_interrupted(
    const AuthenticationSettlementTestPaths &paths, const RequestId &request_id)
    -> Result<InterruptedAuthenticationAudit> {
    const auto directory = checked_test_directory(paths.directory);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    return ::omarchy::privilege::audit_interrupted(directory->get(), ::geteuid(), request_id);
}

auto AuthenticationSettlementTestAccess::scan(const AuthenticationSettlementTestPaths &paths,
                                              const BootIdentity &boot,
                                              const PolicyGeneration profile_epoch,
                                              const PolicyGeneration policy_generation)
    -> Result<std::size_t> {
    const auto directory = checked_test_directory(paths.directory);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto lock = acquire_ledger_lock(directory->get(), LOCK_SH);
    return lock.has_value() ? ::omarchy::privilege::scan(directory->get(), boot, profile_epoch,
                                                         policy_generation)
                            : Result<std::size_t>{std::unexpected{lock.error()}};
}

auto AuthenticationSettlementTestAccess::retire_historical_settled(
    const AuthenticationSettlementTestPaths &paths, const BootIdentity &boot,
    const PolicyGeneration profile_epoch, const PolicyGeneration policy_generation)
    -> Result<std::size_t> {
    const auto directory = checked_test_directory(paths.directory);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto lock = acquire_ledger_lock(directory->get(), LOCK_EX);
    return lock.has_value()
               ? retire_historical_records(directory->get(), boot, profile_epoch, policy_generation)
               : Result<std::size_t>{std::unexpected{lock.error()}};
}

auto AuthenticationSettlementTestAccess::initialize(const AuthenticationSettlementTestPaths &paths)
    -> Result<void> {
    const auto directory = checked_test_directory(paths.directory);
    return directory.has_value() ? initialize_ledger_directory(directory->get(), false, ::geteuid())
                                 : Result<void>{std::unexpected{directory.error()}};
}

auto AuthenticationSettlementTestAccess::has_unsettled_records(
    const AuthenticationSettlementTestPaths &paths) -> Result<bool> {
    const auto directory = checked_test_directory(paths.directory);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto lock = acquire_ledger_lock(directory->get(), LOCK_SH);
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const BootIdentity placeholder{.value = Bytes(32U, std::byte{})};
    const auto inspection = inspect_records(directory->get(), placeholder);
    return inspection.has_value() ? Result<bool>{inspection->has_unsettled_record}
                                  : Result<bool>{std::unexpected{inspection.error()}};
}

auto AuthenticationSettlementTestAccess::has_records_for_boot(
    const AuthenticationSettlementTestPaths &paths, const BootIdentity &boot) -> Result<bool> {
    const auto directory = checked_test_directory(paths.directory);
    if (!directory.has_value()) {
        return std::unexpected{directory.error()};
    }
    const auto lock = acquire_ledger_lock(directory->get(), LOCK_SH);
    if (!lock.has_value()) {
        return std::unexpected{lock.error()};
    }
    const auto inspection = inspect_records(directory->get(), boot);
    return inspection.has_value() ? Result<bool>{inspection->has_boot_record}
                                  : Result<bool>{std::unexpected{inspection.error()}};
}
#endif

} // namespace omarchy::privilege
